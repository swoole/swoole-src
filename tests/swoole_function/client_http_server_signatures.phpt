--TEST--
Swoole: client SSL parameters and HTTP response and server arguments
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
var_dump((new ReflectionMethod(Swoole\Client::class, 'enableSSL'))->getNumberOfParameters());
var_dump((new ReflectionMethod(Swoole\Async\Client::class, 'enableSSL'))->getNumberOfParameters());
$verify = new ReflectionMethod(Swoole\Client::class, 'verifyPeerCert');
$param = $verify->getParameters()[0];
var_dump($param->getName(), (string) $param->getType(), $param->getDefaultValue());

$create = new ReflectionMethod(Swoole\Http\Response::class, 'create');
var_dump($create->getNumberOfRequiredParameters(), $create->getParameters()[1]->getDefaultValue());
if (class_exists(Swoole\Server::class)) {
    $constructor = new ReflectionMethod(Swoole\Server::class, '__construct');
    if ($constructor->getNumberOfRequiredParameters() !== 1) {
        throw new RuntimeException('Only the server host should be required');
    }
    $heartbeat = new ReflectionMethod(Swoole\Server::class, 'heartbeat');
    if ($heartbeat->getParameters()[0]->getDefaultValue() !== false) {
        throw new RuntimeException('heartbeat() only closes idle connections when explicitly requested');
    }
}
?>
--EXPECT--
int(0)
int(1)
string(17) "allow_self_signed"
string(4) "bool"
bool(false)
int(1)
int(-1)
