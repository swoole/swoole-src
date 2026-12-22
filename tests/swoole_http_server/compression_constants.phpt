--TEST--
swoole_http_server: HTTP compression method constants
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('HTTP compression support is required',
    !defined('SWOOLE_HAVE_ZLIB') && !defined('SWOOLE_HAVE_BROTLI') && !defined('SWOOLE_HAVE_ZSTD'));
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Assert::same(SWOOLE_HTTP_COMPRESS_NONE, 0);
if (defined('SWOOLE_HAVE_ZSTD')) {
    Assert::same(SWOOLE_HAVE_ZSTD, true);
}
foreach ([
    ['ZLIB', 'GZIP', 1],
    ['ZLIB', 'DEFLATE', 2],
    ['BROTLI', 'BR', 3],
    ['ZSTD', 'ZSTD', 4],
] as [$feature, $method, $value]) {
    $constant = 'SWOOLE_HTTP_COMPRESS_' . $method;
    Assert::same(defined($constant), defined('SWOOLE_HAVE_' . $feature));
    if (defined($constant)) {
        Assert::same(constant($constant), $value);
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
