--TEST--
swoole_http2_client_coro: send() with a request subclass whose $method is a hooked property
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_php_version_lower_than('8.4');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// A hooked property has no stable slot, so the extension's property reader returns NULL for it.
// The caller must cope with that instead of dereferencing the result.
class HookedMethodRequest extends Swoole\Http2\Request
{
    public $method { get => "GET"; }
}

Co\run(function () {
    $server = stream_socket_server("tcp://127.0.0.1:0");
    $port = (int) substr(strrchr(stream_socket_get_name($server, false), ":"), 1);
    $client = new Swoole\Coroutine\Http2\Client("127.0.0.1", $port);
    $client->set(["timeout" => 0.5]);
    Assert::true($client->connect());
    $request = new HookedMethodRequest();
    $request->path = "/";
    $client->send($request); // must not crash, whatever it returns
});
echo "DONE\n";
?>
--EXPECT--
DONE
