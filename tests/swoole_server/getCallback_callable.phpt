--TEST--
swoole_server: getCallback preserves callable objects, arrays and function names
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
class LegacyServer extends Swoole\Server
{
    public function getCallback(string $event_name): Closure|array|string|null
    {
        return null;
    }
}

foreach ([Swoole\Server::class, Swoole\Server\Port::class] as $class) {
    $type = (new ReflectionMethod($class, 'getCallback'))->getReturnType();
    $types = array_map('strval', $type->getTypes());
    sort($types);
    var_dump($types === ['array', 'null', 'object', 'string']);
}

$server = new Swoole\Server('127.0.0.1', 0);
$handler = new class {
    public function __invoke() {}
    public function receive() {}
};
$server->on('Start', $handler);
var_dump($server->getCallback('Start') === $handler);

$port = $server->ports[0];
$callback = [$handler, 'receive'];
$port->on('Receive', $callback);
var_dump($port->getCallback('Receive') === $callback);
var_dump($server->getCallback('Receive') === $callback);
$port->on('Connect', 'strlen');
var_dump($port->getCallback('Connect') === 'strlen');
var_dump($port->getCallback('Close'));
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
NULL
