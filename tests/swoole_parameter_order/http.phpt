--TEST--
swoole: validate arguments before HTTP context and WebSocket state
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use Swoole\Http;
use SwooleTest\Assert;

rejectTypes(new Http\Cookie(), [
    'withName', 'withValue', 'withPath', 'withDomain', 'withSecure', 'withHttpOnly',
    'withSameSite', 'withPriority', 'withPartitioned', 'withExpires',
]);
rejectTypes(new Http\Request(), ['parse']);
$response = new Http\Response();
rejectTypes($response, ['end', 'sendfile', 'disconnect', 'ping', 'goaway', 'reset', 'recv']);
Assert::throws(fn () => $response->reset(-1), ValueError::class);
if (PHP_INT_SIZE === 8) {
    Assert::throws(fn () => $response->reset(0x100000000), ValueError::class);
}
rejectTypes($response, ['push'], ['data', []]);

$server = new Swoole\Coroutine\Http\Server('127.0.0.1', 0);
rejectTypes($server, ['handle'], [[], 'strlen']);
$onAccept = new ReflectionMethod($server, 'onAccept');
if (PHP_VERSION_ID < 80100) {
    $onAccept->setAccessible(true);
}
try {
    $onAccept->invoke($server, []);
    throw new RuntimeException('onAccept accepted an array');
} catch (TypeError $error) {
    Assert::same(get_class($error), TypeError::class);
    Assert::true(str_starts_with($error->getMessage(), $onAccept->class . '::onAccept()'), $error->getMessage());
}
unset($server);
Swoole\Event::wait();

echo "DONE\n";
?>
--EXPECT--
DONE
