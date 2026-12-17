--TEST--
swoole_server: validate before checking server state and preserve empty destructors
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!class_exists(Swoole\Server::class)) die('skip requires Swoole Server');
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use function SwooleTest\checkEmptyDestructor;
use function SwooleTest\rejectExtraArguments;

$server = new Swoole\Server('127.0.0.1', 0, SWOOLE_BASE);
rejectExtraArguments($server, ['start', 'stats', 'getWorkerId', 'getManagerPid', 'getMasterPid', 'shutdown']);
rejectExtraArguments($server->connections, ['__construct', 'rewind', 'valid', 'current', 'next', 'key', 'count']);
$port = $server->ports[0];
if (method_exists($port, 'getSocket')) {
    rejectExtraArguments($port, ['getSocket']);
}
checkEmptyDestructor($port);
checkEmptyDestructor($server->connections);
checkEmptyDestructor($server);

echo "DONE\n";
?>
--EXPECT--
DONE
