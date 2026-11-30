--TEST--
swoole_http2_server: advertise Vary: Accept-Encoding
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('gzencode');
skip_if_curl_no_http2();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/http_vary_fixture.inc';

Assert::setThrowException(true);

use Swoole\Http2\Request as Http2Request;

$conversions    = new Swoole\Atomic();
$pm             = new ProcessManager();
$pm->parentFunc = function () use ($pm, $conversions) {
    try {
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
            $req          = new Http2Request();
            $req->path    = '/';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip;q=0'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::false(isset($resp->headers['content-encoding']));
            Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

            // Negotiated representation.
            $req          = new Http2Request();
            $req->path    = '/';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::same($resp->headers['content-encoding'] ?? null, 'gzip');
            Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

            // The application owns the representation encoding, so no negotiation is advertised.
            $req          = new Http2Request();
            $req->path    = '/custom';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::same($resp->headers['content-encoding'] ?? null, 'gzip');
            Assert::false(isset($resp->headers['vary']));

            // Bodies below compression_min_length are not negotiated at all.
            $req          = new Http2Request();
            $req->path    = '/small';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::false(isset($resp->headers['content-encoding']));
            Assert::false(isset($resp->headers['vary']));

            // 304 selects the cached representation and must keep its negotiation metadata.
            $req          = new Http2Request();
            $req->path    = '/not-modified';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::same($resp->statusCode, 304);
            Assert::false(isset($resp->headers['content-encoding']));
            Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

            // A streaming response is never compressed chunk by chunk, so it must not advertise the negotiation.
            $req          = new Http2Request();
            $req->path    = '/stream';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::false(isset($resp->headers['content-encoding']));
            Assert::false(isset($resp->headers['vary']));

            // A content type outside http_compression_types is never negotiated.
            $req          = new Http2Request();
            $req->path    = '/raw';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::false(isset($resp->headers['content-encoding']));
            Assert::same($vary_tokens($resp->headers), ['origin']);

            // The MIME filter must also run for an identity request, or the default text/html decision
            // leaks through and advertises a negotiation the response is not part of.
            $req          = new Http2Request();
            $req->path    = '/raw';
            $req->headers = ['Host' => '127.0.0.1'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::same($vary_tokens($resp->headers), ['origin']);

            // HEAD mirrors the GET representation it describes, including its encoding.
            $req          = new Http2Request();
            $req->method  = 'HEAD';
            $req->path    = '/';
            $req->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => 'gzip'];
            $cli->send($req);
            $resp = $cli->recv();
            Assert::assert($resp);
            Assert::same($resp->headers['content-encoding'] ?? null, 'gzip');
            Assert::same($vary_tokens($resp->headers), ['accept-encoding']);

            // An empty HEAD response has no sent body, so the length check must not drop Vary.
            foreach (['gzip', null] as $encoding) {
                $req          = new Http2Request();
                $req->method  = 'HEAD';
                $req->path    = '/head-empty';
                $req->headers = $encoding === null ? ['Host' => '127.0.0.1'] : ['Host' => '127.0.0.1', 'Accept-Encoding' => $encoding];
                $cli->send($req);
                $resp = $cli->recv();
                Assert::assert($resp);
                Assert::false(isset($resp->headers['content-encoding']));
                Assert::same($vary_tokens($resp->headers), ['accept-encoding']);
            }
            $cli->close();
        });
        http_vary_assert_fields($pm->getFreePort(), $conversions, true);
    } finally {
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm, $conversions) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE, SWOOLE_SOCK_TCP);
    $http->set([
        'worker_num'             => 1,
        'log_file'               => '/dev/null',
        'open_http2_protocol'    => true,
        'http_compression'       => true,
        'http_compression_types' => ['text/html'],
    ]);
    $http->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function ($request, $response) use ($conversions) {
        http_vary_response($request, $response, $conversions);
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
