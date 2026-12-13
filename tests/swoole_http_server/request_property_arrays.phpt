--TEST--
swoole_http_server: fragmented parsing follows current property arrays and preserves copies
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$request = Swoole\Http\Request::create();
$request->header = ['x-seed' => 'header'];
$request->server = ['seed' => 'server'];
$request->get = ['seed' => 'get'];
$request->cookie = ['seed' => 'cookie'];
$request->post = ['seed' => 'post'];
$headers = $request->header;
$server = $request->server;
$get = $request->get;
$cookie = $request->cookie;
$post = $request->post;
$head = "POST /?q=value HTTP/1.1\r\nHost: localhost\r\nCookie: token=yes\r\n" .
    "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\n";
Assert::same($request->parse($head), strlen($head));
Assert::false($request->isCompleted());
Assert::same($request->parse('a=value'), 7);
Assert::true($request->isCompleted());
Assert::same($headers, ['x-seed' => 'header']);
Assert::same($server, ['seed' => 'server']);
Assert::same($get, ['seed' => 'get']);
Assert::same($cookie, ['seed' => 'cookie']);
Assert::same($post, ['seed' => 'post']);
Assert::same($request->header['host'], 'localhost');
Assert::same($request->server['request_method'], 'POST');
Assert::true(is_float($request->server['request_time_float']));
Assert::same($request->server['request_time'], (int) $request->server['request_time_float']);
Assert::same($request->get['q'], 'value');
Assert::same($request->cookie['token'], 'yes');
Assert::same($request->post['a'], 'value');
unset($request);

// A property replacement between input fragments must be used by the next parse.
$request = Swoole\Http\Request::create();
$first = "GET / HTTP/1.1\r\nHost: localhost\r\n";
Assert::same($request->parse($first), strlen($first));
$old = $request->header;
$request->header = ['x-replaced' => 'yes'];
$second = "X-Next: next\r\n\r\n";
Assert::same($request->parse($second), strlen($second));
Assert::same($request->header, ['x-replaced' => 'yes', 'x-next' => 'next']);
Assert::same($old, ['host' => 'localhost']);
unset($request);

// Merely assigning tmpfiles must not turn an ordinary request into an upload.
$file = tempnam(sys_get_temp_dir(), 'swoole-property-');
$request = Swoole\Http\Request::create();
$request->tmpfiles = [$file];
unset($request);
Assert::true(file_exists($file));
unlink($file);
echo "DONE\n";
?>
--EXPECT--
DONE
