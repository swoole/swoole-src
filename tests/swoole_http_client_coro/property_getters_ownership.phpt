--TEST--
swoole_http_client_coro: property getters return owned values and preserve array copy-on-write
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
$client = new Swoole\Coroutine\Http\Client('127.0.0.1', 1);
if ($client->getBody() !== '' || $client->getHeaders() !== null
    || $client->getCookies() !== null || $client->getStatusCode() !== 0) {
    throw new RuntimeException('Incorrect default property values');
}
$body = str_repeat("body\0", 32);
$client->body = $body;
$client->headers = ['x-test' => $body];
$client->cookies = ['session' => $body];
$client->statusCode = 207;
$returnedBody = $client->getBody();
$headers = $client->getHeaders();
$cookies = $client->getCookies();
if ($returnedBody !== $body || $client->getStatusCode() !== 207) {
    throw new RuntimeException('Property getter lost its value');
}
$headers['x-test'] = 'changed';
$cookies['session'] = 'changed';
if ($client->headers !== ['x-test' => $body] || $client->cookies !== ['session' => $body]) {
    throw new RuntimeException('Returned arrays modified the client properties');
}
$reference =& $client->headers;
$headers = $client->getHeaders();
$headers['another'] = 'changed';
if ($reference !== ['x-test' => $body]) {
    throw new RuntimeException('Getter returned a property reference');
}
unset($headers, $cookies, $returnedBody);
$returnedBody = $client->getBody();
$headers = $client->getHeaders();
$cookies = $client->getCookies();
unset($reference, $client);
if ($returnedBody !== $body || $headers !== ['x-test' => $body] || $cookies !== ['session' => $body]) {
    throw new RuntimeException('Returned values did not outlive their client');
}
echo "DONE\n";
?>
--EXPECT--
DONE
