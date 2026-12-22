--TEST--
swoole_http_client_coro: get() with a subclass whose $requestBody is a hooked property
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
class HookedBodyClient extends Swoole\Coroutine\Http\Client
{
    public $requestBody { get => "x"; }
}

Co\run(function () {
    $server = stream_socket_server("tcp://127.0.0.1:0");
    $port = (int) substr(strrchr(stream_socket_get_name($server, false), ":"), 1);
    $client = new HookedBodyClient("127.0.0.1", $port);
    $client->set(["timeout" => 0.5]);
    $client->get("/"); // must not crash, whatever it returns
});
echo "DONE\n";
?>
--EXPECT--
DONE
