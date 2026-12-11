--TEST--
swoole_http_server: offset property arrays survive PHP conversions in HTTP/1 and HTTP/2
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

class PropertyCallbackValue
{
    public function __construct(private ?Closure $callback)
    {
    }

    public function __toString(): string
    {
        $callback = $this->callback;
        $this->callback = null;
        if ($callback !== null) {
            $callback();
        }
        return 'saved';
    }
}

foreach ([false, true] as $coroutines) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm) {
        try {
            Swoole\Coroutine\run(function () use ($pm) {
                $http1 = new Swoole\Coroutine\Http\Client('127.0.0.1', $pm->getFreePort());
                $http2 = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
                Assert::true($http2->connect());
                foreach (['/replace', '/append', '/nested', '/trailer', '/invalid'] as $path) {
                    foreach ([false, true] as $h2) {
                        if ($h2) {
                            $request = new Swoole\Http2\Request;
                            $request->path = $path;
                            Assert::greaterThan($http2->send($request), 0);
                            $response = $http2->recv();
                            Assert::isInstanceOf($response, Swoole\Http2\Response::class);
                            $headers = $response->headers;
                            Assert::same($response->data, 'OK');
                        } else {
                            Assert::true($http1->get($path));
                            $headers = $http1->headers;
                            Assert::same($http1->body, 'OK');
                        }
                        if ($path === '/nested') {
                            Assert::same($headers['x-list'], $h2 ? 'tail' : ['saved', 'tail']);
                            Assert::same($headers['x-after'], 'after');
                        } elseif ($path !== '/invalid') {
                            Assert::same($headers['x-callback'], 'saved');
                            Assert::same($headers['x-after'], 'after');
                        }
                        Assert::false(isset($headers['x-late']));
                    }
                }
                $http1->close();
                $http2->close();
            });
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $coroutines) {
        $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
        $server->set([
            'worker_num' => 1,
            'log_file' => '/dev/null',
            'open_http2_protocol' => true,
            'http_compression' => false,
            'enable_coroutine' => $coroutines,
        ]);
        $server->on('WorkerStart', function () use ($pm) {
            $pm->wakeup();
        });
        $server->on('Request', function ($request, $response) {
            $path = $request->server['request_uri'];
            if ($path === '/invalid') {
                $response->header = new PropertyCallbackValue(static function () {
                    throw new RuntimeException('a non-array property must be ignored');
                });
                $response->cookie = 'not an array';
                $response->trailer = 42;
                if ($request->streamId > 0) {
                    $request->server = 'not an array';
                    Assert::false($request->getMethod());
                    $request->server = [];
                    Assert::false($request->getMethod());
                }
            } elseif ($path === '/nested') {
                $entries = [new PropertyCallbackValue(function () use ($response) {
                    $response->header['X-List'][] = 'late';
                }), 'tail'];
                $response->header = ['X-List' => &$entries, 'X-After' => 'after'];
            } elseif ($path === '/trailer') {
                $response->write('O');
                $response->trailer('x-unused', null);
                $response->trailer = [
                    'x-callback' => new PropertyCallbackValue(function () use ($response) {
                        $response->trailer = ['x-late' => 'late'];
                    }),
                    'x-after' => 'after',
                ];
                $response->end('K');
                return;
            } else {
                $response->header = [
                    'X-Callback' => new PropertyCallbackValue(function () use ($response, $path) {
                        if ($path === '/replace') {
                            $response->header = ['X-Late' => 'late'];
                        } else {
                            $response->header('X-Late', 'late');
                        }
                    }),
                    'X-After' => 'after',
                ];
            }
            $response->end('OK');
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
