--TEST--
swoole: check arguments before server and worker state
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!class_exists(Swoole\Server::class)) die('skip requires Swoole Server');
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use Swoole\WebSocket\Server;

$server = new Server('127.0.0.1', 0, SWOOLE_BASE);
rejectTypes($server, [
    '__construct', 'close', 'pause', 'resume', 'reload', 'heartbeat', 'getClientInfo', 'getClientList',
    'exists', 'protect', 'getWorkerStatus', 'getWorkerPid', 'stop', 'disconnect', 'ping', 'isEstablished',
]);
if (method_exists($server, 'getSocket')) {
    rejectTypes($server, ['getSocket']);
}
rejectTypes($server, ['set', 'taskWaitMulti', 'taskCo'], [false]);
rejectTypes($server, ['send', 'sendfile', 'sendwait', 'bind'], [1, []]);
rejectTypes($server, ['taskwait', 'task', 'sendMessage'], ['data', []]);
rejectTypes($server, ['listen'], [[], 0, SWOOLE_SOCK_TCP]);
rejectTypes($server, ['sendto'], [[], 1234, 'data']);
rejectTypes($server, ['addCommand'], [[], 1, 'strlen']);
rejectTypes($server, ['command'], [[], 0, 0, 'data']);
rejectTypes($server, ['push'], [[], 'data']);
rejectTypes($server->ports[0], ['on'], [[], 'strlen']);

// These methods parse mixed arguments. Missing arguments must still fail before state checks.
foreach (['on', 'addProcess', 'finish'] as $method) {
    expectParameterError([$server, $method], [], ArgumentCountError::class);
}
expectParameterError([new Swoole\Server\Task(), 'finish'], [], ArgumentCountError::class);
foreach (['offsetExists', 'offsetGet'] as $method) {
    expectParameterError([$server->connections, $method], [], ArgumentCountError::class);
}

echo "DONE\n";
?>
--EXPECT--
DONE
