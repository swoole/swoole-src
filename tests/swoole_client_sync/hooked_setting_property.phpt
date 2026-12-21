--TEST--
swoole_client_sync: connect() with a subclass whose $setting is a hooked property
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
class HookedSettingClient extends Swoole\Client
{
    public $setting { get => null; }
}

$server = stream_socket_server("tcp://127.0.0.1:0");
$port = (int) substr(strrchr(stream_socket_get_name($server, false), ":"), 1);
$client = new HookedSettingClient(SWOOLE_SOCK_TCP);
Assert::true($client->connect("127.0.0.1", $port, 0.5));
echo "DONE\n";
?>
--EXPECT--
DONE
