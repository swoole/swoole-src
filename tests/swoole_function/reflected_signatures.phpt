--TEST--
Swoole: reflection describes client, HTTP and timer signatures
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
function checkSignature(bool $ok, string $method): void {
    if (!$ok) {
        throw new RuntimeException($method);
    }
}

foreach (['cookie', 'rawcookie', 'setCookie', 'setRawCookie'] as $method) {
    $param = (new ReflectionMethod(Swoole\Http\Response::class, $method))->getParameters()[0];
    checkSignature($param->getName() === 'name_or_object', $method);
    $types = array_map('strval', $param->getType()->getTypes());
    sort($types);
    checkSignature($types === [Swoole\Http\Cookie::class, 'string'], $method);
}

$create = new ReflectionMethod(Swoole\Http\Response::class, 'create');
checkSignature($create->getNumberOfRequiredParameters() === 1, 'Response::create');
$recv = new ReflectionMethod(Swoole\Client::class, 'recv');
checkSignature($recv->getParameters()[0]->getDefaultValue() === 65535, 'Client::recv');
$verify = new ReflectionMethod(Swoole\Client::class, 'verifyPeerCert');
checkSignature($verify->getParameters()[0]->getDefaultValue() === false, 'Client::verifyPeerCert');

$info = new ReflectionMethod(Swoole\Timer::class, 'info');
$types = array_map('strval', $info->getReturnType()->getTypes());
sort($types);
checkSignature($types === ['array', 'false', 'null'], 'Timer::info');
if (class_exists(Swoole\Server::class)) {
    $server = new ReflectionClass(Swoole\Server::class);
    checkSignature($server->getConstructor()->getNumberOfRequiredParameters() === 1, 'Server::__construct');
    checkSignature((string) $server->getMethod('getCallback')->getReturnType() === '?callable', 'Server::getCallback');
}
echo "DONE\n";
?>
--EXPECT--
DONE
