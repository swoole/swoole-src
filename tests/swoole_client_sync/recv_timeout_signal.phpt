--TEST--
swoole_client_sync: a signal callback cannot extend the receive deadline
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Process;

swoole_async_set(['enable_signalfd' => false, 'enable_kqueue' => false]);
$server = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) explode(':', stream_socket_get_name($server, false))[1];
$client = new Swoole\Client(SWOOLE_SOCK_TCP);
Assert::true($client->connect('127.0.0.1', $port, 0.5));
$peer = stream_socket_accept($server);

$handled = false;
Assert::true(Process::signal(SIGALRM, function () use ($peer, &$handled) {
    Process::alarm(-1);
    // The byte becomes readable only after the original receive deadline.
    usleep(600000);
    Assert::same(fwrite($peer, 'x'), 1);
    $handled = true;
}));
try {
    Assert::true(Process::alarm(50000));
    Assert::false(@$client->recv());
    Assert::true($handled, 'The signal callback must run before the receive returns');
    Assert::same($client->errCode, SOCKET_EAGAIN);
    Assert::same($client->recv(), 'x');
} finally {
    Process::alarm(-1);
    Process::signal(SIGALRM, null);
    $client->close();
    fclose($peer);
    fclose($server);
}
echo "DONE\n";
?>
--EXPECT--
DONE
