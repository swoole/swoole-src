--TEST--
swoole_http2_server: advertise Vary: Accept-Encoding
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('gzencode');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Http2\Request as Http2Request;

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Coroutine\run(function () use ($pm) {
        $cli = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
        $cli->set(['timeout' => 5]);
        Assert::true($cli->connect());

        $vary_tokens = function ($headers) {
            $vary = $headers['vary'] ?? null;
            if (is_array($vary)) {
                $vary = implode(',', $vary);
            }
            return array_map('trim', explode(',', strtolower((string) $vary)));
        };

        // Identity representation: same cache key as the compressed one, so Vary is still required.
        $req = new Http2Request;
        $req->path = '/';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip;q=0'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::false(isset($resp->headers['content-encoding']));
        Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

        // Negotiated representation.
        $req = new Http2Request;
        $req->path = '/';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same($resp->headers['content-encoding'] ?? null, 'gzip');
        Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

        // The application owns the representation encoding, so no negotiation is advertised.
        $req = new Http2Request;
        $req->path = '/custom';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same($resp->headers['content-encoding'] ?? null, 'gzip');
        Assert::false(isset($resp->headers['vary']));

        // Bodies below compression_min_length are not negotiated at all.
        $req = new Http2Request;
        $req->path = '/small';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::false(isset($resp->headers['content-encoding']));
        Assert::false(isset($resp->headers['vary']));

        // An application Vary field is replayed as its own field and Accept-Encoding is appended
        // after it. The test client keeps only the last value, so the automatic field is observed.
        $req = new Http2Request;
        $req->path = '/vary';
        $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

        // "*" is a complete Vary value; it must never be combined with other tokens.
        $req = new Http2Request;
        $req->path = '/wildcard';
        $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same($vary_tokens($resp->headers), ['*']);

        // A Stringable header must be converted once: the token scanner has to inspect the same
        // bytes that are emitted.
        @unlink('/tmp/swoole_vary_stringable');
        $req = new Http2Request;
        $req->path = '/stringable';
        $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same(trim((string) @file_get_contents('/tmp/swoole_vary_stringable')), '1');
        Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

        // 304 selects the cached representation and must keep its negotiation metadata.
        $req = new Http2Request;
        $req->path = '/not-modified';
        $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same($resp->statusCode, 304);
        Assert::false(isset($resp->headers['content-encoding']));
        Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

        // A streaming response is never compressed chunk by chunk, so it must not advertise the negotiation.
        $req = new Http2Request;
        $req->path = '/stream';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::false(isset($resp->headers['content-encoding']));
        Assert::false(isset($resp->headers['vary']));

        // A content type outside http_compression_types is never negotiated.
        $req = new Http2Request;
        $req->path = '/raw';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::false(isset($resp->headers['content-encoding']));
        Assert::same($vary_tokens($resp->headers), ['origin']);

        // The MIME filter must also run for an identity request, or the default text/html decision
        // leaks through and advertises a negotiation the response is not part of.
        $req = new Http2Request;
        $req->path = '/raw';
        $req->headers = ['Host' => '127.0.0.1'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same($vary_tokens($resp->headers), ['origin']);

        // HEAD mirrors the GET representation it describes, including its encoding.
        $req = new Http2Request;
        $req->method = 'HEAD';
        $req->path = '/';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
        $cli->send($req);
        $resp = $cli->recv();
        Assert::assert($resp);
        Assert::same($resp->headers['content-encoding'] ?? null, 'gzip');
        Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

        // An empty HEAD response has no sent body, so the length check must not drop Vary.
        foreach (['gzip', null] as $encoding) {
            $req = new Http2Request;
            $req->method = 'HEAD';
            $req->path = '/head-empty';
            $req->headers = $encoding === null ? ['Host' => '127.0.0.1'] : ['Host' => '127.0.0.1', 'Accept-Encoding' => $encoding];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::false(isset($resp->headers['content-encoding']));
            Assert::same($vary_tokens($resp->headers), ['accept-encoding']);
        }
        $cli->close();
    });
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE, SWOOLE_SOCK_TCP);
    $http->set([
        'log_file' => '/dev/null',
        'open_http2_protocol' => true,
        'http_compression' => true,
        'http_compression_types' => ['text/html'],
    ]);
    $http->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function ($request, $response) {
        $uri = $request->server['request_uri'];
        if ($uri === '/custom') {
            $body = str_repeat('swoole vary ', 64);
            $response->header('Content-Encoding', 'gzip');
            $response->end(gzencode($body));
        } elseif ($uri === '/small') {
            $response->end('small');
        } elseif ($uri === '/vary') {
            $response->header('Vary', 'Origin');
            $response->end(str_repeat('swoole vary ', 64));
        } elseif ($uri === '/raw') {
            $response->header('Vary', 'Origin');
            $response->header('Content-Type', 'text/raw');
            $response->end(str_repeat('swoole vary ', 64));
        } elseif ($uri === '/head-empty') {
            $response->end();
        } elseif ($uri === '/wildcard') {
            $response->header('Vary', '*');
            $response->end(str_repeat('swoole vary ', 64));
        } elseif ($uri === '/stringable') {
            $response->header('Vary', new class {
                private int $calls = 0;

                public function __toString(): string
                {
                    file_put_contents('/tmp/swoole_vary_stringable', (string) ++$this->calls);
                    return $this->calls === 1 ? 'Origin' : 'Accept-Encoding';
                }
            });
            $response->end(str_repeat('swoole vary ', 64));
        } elseif ($uri === '/not-modified') {
            $response->status(304);
            $response->end();
        } elseif ($uri === '/stream') {
            $response->write('swoole ');
            $response->write('stream');
            $response->end();
        } else {
            $response->end(str_repeat('swoole vary ', 64));
        }
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
