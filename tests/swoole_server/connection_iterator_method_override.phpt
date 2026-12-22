--TEST--
swoole_server: connection iterator dispatches methods on the runtime class
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
class IteratorServer extends Swoole\Server
{
    public function exists(int $fd): bool
    {
        return $fd === 17;
    }

    public function getClientInfo(int $fd, int $reactor_id = -1, bool $ignoreError = false): false|array
    {
        if ($fd === 18) {
            throw new RuntimeException('lookup failed');
        }
        return ['fd' => $fd, 'label' => str_repeat('x', 3)];
    }
}

$server = new IteratorServer('127.0.0.1', 0, SWOOLE_BASE);
var_dump(isset($server->connections[17]), isset($server->connections[18]));
$info = $server->connections[17];
var_dump($info);
try {
    $server->connections[18];
} catch (RuntimeException $e) {
    echo $e->getMessage(), "\n";
}
// The iterator result owns its data independently of the server.
unset($server);
var_dump($info['label']);
?>
--EXPECT--
bool(true)
bool(false)
array(2) {
  ["fd"]=>
  int(17)
  ["label"]=>
  string(3) "xxx"
}
lookup failed
string(3) "xxx"
