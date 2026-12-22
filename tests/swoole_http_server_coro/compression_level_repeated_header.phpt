--TEST--
swoole_http_server_coro: repeated Accept-Encoding headers preserve the configured compression level
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_constant_not_defined('SWOOLE_HAVE_ZSTD');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Server;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

function compression_level_repeated_header_body(int $port, array $encodings, string $expectedEncoding): string
{
    $socket = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    try {
        Assert::true($socket->connect('127.0.0.1', $port, 3));
        $request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n";
        foreach ($encodings as $encoding) {
            $request .= "Accept-Encoding: $encoding\r\n";
        }
        $request .= "\r\n";
        Assert::same($socket->sendAll($request, 3), strlen($request));

        $raw = '';
        $offset = null;
        $length = null;
        while ($offset === null || strlen($raw) - $offset < $length) {
            $data = $socket->recv(65536, 3);
            Assert::notEmpty($data);
            $raw .= $data;
            if ($offset === null && ($end = strpos($raw, "\r\n\r\n")) !== false) {
                $headers = substr($raw, 0, $end);
                Assert::contains($headers, '200 OK');
                Assert::same(preg_match('/^Content-Length: (\d+)\r?$/mi', $headers, $matches), 1);
                $length = (int) $matches[1];
                Assert::greaterThan($length, 0);
                Assert::same(preg_match('/^Content-Encoding: ([^\r\n]+)\r?$/mi', $headers, $matches), 1);
                Assert::same($matches[1], $expectedEncoding);
                $offset = $end + 4;
            }
        }
        return substr($raw, $offset, $length);
    } finally {
        $socket->close();
    }
}

Assert::setThrowException(true);
Coroutine\run(function () {
    $body = str_repeat(implode(':', range(0, 1023)), 8);
    foreach ([0, 12, 127] as $level) {
        $server = new Server('127.0.0.1', 0);
        $server->set(['http_compression' => true, 'http_compression_level' => $level]);
        $server->handle('/', fn ($request, $response) => $response->end($body));
        Coroutine::create(fn () => $server->start());
        try {
            $expected = compression_level_repeated_header_body($server->port, ['zstd;q=1'], 'zstd');
            $firstEncodings = ['gzip;q=0.5', 'deflate;q=0.5'];
            if (defined('SWOOLE_HAVE_BROTLI')) {
                $firstEncodings[] = 'br;q=0.5';
            }
            foreach ($firstEncodings as $firstEncoding) {
                $actual = compression_level_repeated_header_body(
                    $server->port,
                    [$firstEncoding, 'zstd;q=1'],
                    'zstd'
                );
                Assert::same($actual, $expected);
            }
        } finally {
            $server->shutdown();
        }
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
