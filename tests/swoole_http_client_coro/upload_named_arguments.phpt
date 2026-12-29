--TEST--
swoole_http_client_coro: nullable upload metadata and named arguments in strict mode
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

$client = new Swoole\Coroutine\Http\Client('127.0.0.1');
$path = str_replace('\\', '/', __FILE__);
$client->addFile($path, 'file', offset: 1, length: 3);
$client->addData(data: "a\0b", name: 'raw', filename: 'x.txt');
$client->addData('abc', 'field', null, null);

[$file, $raw, $field] = $client->uploadFiles;
var_dump($file['filename'] === basename($path), $file['offset'], $file['size']);
var_dump($raw['content'] === "a\0b", $raw['filename'], $raw['type']);
var_dump($field['filename'], $field['type']);
?>
--EXPECT--
bool(true)
int(1)
int(3)
bool(true)
string(5) "x.txt"
string(24) "application/octet-stream"
string(5) "field"
string(24) "application/octet-stream"
