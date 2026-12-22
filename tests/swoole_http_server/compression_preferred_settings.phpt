--TEST--
swoole_http_server: validate supported compression preferences and reset to automatic negotiation
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist('Swoole\Http\Server');
skip('HTTP compression support is required',
    !defined('SWOOLE_HAVE_ZLIB') && !defined('SWOOLE_HAVE_BROTLI') && !defined('SWOOLE_HAVE_ZSTD'));
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Assert::setThrowException(true);
$server = new Swoole\Http\Server('127.0.0.1', get_one_free_port());
$invalid = [-1, 5, PHP_INT_MIN, PHP_INT_MAX];
foreach (['GZIP' => 1, 'DEFLATE' => 2, 'BR' => 3, 'ZSTD' => 4] as $method => $value) {
    if (!defined('SWOOLE_HTTP_COMPRESS_' . $method)) {
        $invalid[] = $value;
    }
}
foreach ($invalid as $value) {
    try {
        $server->set(['http_compression_preferred' => $value]);
        Assert::true(false, 'invalid compression preference must throw');
    } catch (Swoole\Exception $exception) {
        Assert::same($exception->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
        Assert::contains($exception->getMessage(), 'http_compression_preferred');
    }
    Assert::null($server->setting);
}
foreach (['GZIP', 'DEFLATE', 'BR', 'ZSTD', 'NONE'] as $method) {
    $constant = 'SWOOLE_HTTP_COMPRESS_' . $method;
    if (defined($constant)) {
        $value = constant($constant);
        Assert::true($server->set(['http_compression_preferred' => $value]));
        Assert::same($server->setting['http_compression_preferred'], $value);
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
