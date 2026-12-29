--TEST--
swoole_http_server: validate final public response fields in HTTP/1 and HTTP/2
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_http2();
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/config.php';
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/lib/src/ProcessManager.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

use SwooleTest\Assert;

class_alias(SwooleTest\ProcessManager::class, 'ProcessManager');

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm) {
        try {
            $socket = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort());
            stream_set_timeout($socket, 3);
            foreach (['fields', 'empty', 'plain'] as $path) {
                fwrite($socket, "GET /$path HTTP/1.1\r\nHost: localhost\r\n\r\n");
                $headers = stream_get_line($socket, 65536, "\r\n\r\n");
                Assert::notSame($headers, false);
                Assert::notContains(strtolower($headers), 'owned');
                Assert::notContains($headers, "\0");
                Assert::contains(strtolower($headers), 'x-kept: safe');
                if ($path === 'fields') {
                    Assert::contains($headers, 'Set-Cookie: safe=ok');
                    Assert::contains(strtolower($headers), 'x-list: safe');
                }
                $trailers = $path === 'fields' ? "x-kept-trailer: safe\r\n" : '';
                $expected = "4\r\nbody\r\n4\r\ntail\r\n0\r\n$trailers\r\n";
                Assert::same(http2_test_read_exact($socket, strlen($expected)), $expected);
            }
            fclose($socket);

            Swoole\Coroutine\run(function () use ($pm) {
                $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
                Assert::true($client->connect());
                foreach (['fields', 'empty', 'plain'] as $path) {
                    $request = new Swoole\Http2\Request;
                    $request->path = '/' . $path;
                    Assert::greaterThan($client->send($request), 0);
                    $response = $client->recv(3);
                    Assert::isInstanceOf($response, Swoole\Http2\Response::class);
                    Assert::same($response->statusCode, 200);
                    Assert::same($response->data, 'bodytail');
                    Assert::same($response->headers['x-kept'], 'safe');
                    foreach ($response->headers as $key => $value) {
                        Assert::notContains($key, 'owned');
                        foreach ((array) $value as $field) {
                            Assert::notContains($field, 'owned');
                            Assert::notContains($field, "\0");
                        }
                    }
                    if ($path === 'fields') {
                        Assert::same($response->headers['set-cookie'], 'safe=ok');
                        Assert::same($response->headers['x-kept-trailer'], 'safe');
                        Assert::same($response->headers['x-list'], 'safe');
                    } else {
                        Assert::false(isset($response->headers['x-kept-trailer']));
                    }
                }
                $client->close();
            });
        } finally {
            $pm->kill();
        }
        echo "DONE\n";
    };
    $pm->childFunc = function () use ($pm, $mode) {
        // HTTP/2 may serialize on a background writer after end() returns.
        set_error_handler(static fn() => true);
        http2_trailer_server($pm, $mode, function ($request, $response) {
            $warnings = 0;
            set_error_handler(function () use (&$warnings) {
                $warnings++;
                return true;
            });
            try {
                $path = $request->server['request_uri'];
                $response->header = ['x-kept' => 'safe'];
                if ($path !== '/plain') {
                    foreach (["\r", "\n", "\r\n", "\0"] as $index => $bad) {
                        // These helpers only store fields, including embedded NUL in formatted keys.
                        Assert::true($response->header("x-helper-$index{$bad}owned", 'bad'));
                        Assert::true($response->header("x-value-$index", "bad{$bad}owned"));
                        Assert::true($response->trailer("x-helper-$index{$bad}owned", 'bad'));
                        Assert::true($response->trailer("x-value-$index", "bad{$bad}owned"));
                        // Public arrays can also replace previously valid helper values.
                        $response->header["x-direct-$index{$bad}owned"] = 'bad';
                        $response->trailer["x-direct-$index{$bad}owned"] = 'bad';
                        $response->cookie[] = "bad=value{$bad}owned";
                    }
                    Assert::true($response->header('x-overwritten', 'safe'));
                    $response->header['x-overwritten'] = "bad\r\nowned: yes";
                    if ($path === '/fields') {
                        $response->header['x-list'] = ["bad\nowned", 'safe'];
                        Assert::true($response->cookie('safe', 'ok'));
                        Assert::true($response->trailer('x-kept-trailer', 'safe'));
                    }
                }
                Assert::same($warnings, 0, 'Helpers must defer field validation');
                Assert::true($response->write('body'));
                Assert::true($response->end('tail'));
            } finally {
                restore_error_handler();
            }
        }, ['open_http2_protocol' => true, 'http_compression' => false]);
    };
    $pm->childFirst();
    $pm->run();
}
?>
--EXPECT--
DONE
DONE
DONE
