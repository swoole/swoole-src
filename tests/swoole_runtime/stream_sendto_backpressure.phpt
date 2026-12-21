--TEST--
swoole_runtime: stream_socket_sendto honors blocking mode, timeout and cancellation with a destination
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Socket;
use Swoole\Event;
use Swoole\Runtime;
use SwooleTest\Assert;

Assert::setThrowException(true);
Runtime::enableCoroutine(SWOOLE_HOOK_TCP | SWOOLE_HOOK_UDP);

function blockedSender(): array
{
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->setOption(SOL_SOCKET, SO_RCVBUF, 4096));
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $target = '127.0.0.1:' . $listener->getsockname()['port'];
    $sender = stream_socket_client('tcp://' . $target, $errno, $error, 1);
    Assert::true(is_resource($sender));
    $peer = $listener->accept(1);
    Assert::isInstanceOf($peer, Socket::class);
    $listener->close();
    $native = socket_import_stream($sender);
    Assert::true(socket_set_option($native, SOL_SOCKET, SO_SNDBUF, 4096));
    Assert::true(stream_set_blocking($sender, false));
    Assert::true(stream_set_timeout($sender, 1));

    // The peer does not read yet. Stop only after a real would-block result, without depending on sleeps.
    $bytes = 0;
    $payload = str_repeat('x', 65536);
    for ($i = 0; $i < 1024; ++$i) {
        $sent = @stream_socket_sendto($sender, $payload, 0, $target);
        if ($sent === -1) {
            return [$sender, $peer, $target, $bytes];
        }
        Assert::greaterThan($sent, 0);
        $bytes += $sent;
    }
    throw new RuntimeException('Failed to fill the send buffer');
}

function sendUntilBlocked($sender, string $payload, ?string $target = null): int
{
    // A TCP ACK can free space after the first EAGAIN, especially on macOS.
    for ($i = 0; $i < 1024; ++$i) {
        $sent = $target === null
            ? @stream_socket_sendto($sender, $payload)
            : @stream_socket_sendto($sender, $payload, 0, $target);
        if ($sent === -1) {
            return $sent;
        }
        Assert::greaterThan($sent, 0);
    }
    throw new RuntimeException('Failed to exhaust the peer receive window');
}

Coroutine\run(function () {
    [$sender, $peer, $target, $bytes] = blockedSender();
    Assert::true(stream_set_blocking($sender, true));
    $received = new Channel(1);
    $readerStarted = false;
    // Reading starts only after the blocking send yields to the reactor.
    Event::defer(static function () use ($peer, $received, &$readerStarted) {
        Coroutine::create(static function () use ($peer, $received, &$readerStarted) {
            $readerStarted = true;
            $data = '';
            while (($chunk = $peer->recv(65536, 2)) !== '') {
                Assert::true($chunk !== false);
                $data .= $chunk;
            }
            $peer->close();
            $received->push($data);
        });
    });
    $payload = str_repeat('y', 65536);
    $expected = str_repeat('x', $bytes);
    for ($i = 0; $i < 1024 && !$readerStarted; ++$i) {
        $sent = stream_socket_sendto($sender, $payload, 0, $target);
        Assert::greaterThan($sent, 0);
        $expected .= substr($payload, 0, $sent);
    }
    Assert::true($readerStarted);
    fclose($sender);
    Assert::same($received->pop(2), $expected);

    // A finite stream timeout also applies to destination-address sends.
    [$sender, $peer, $target] = blockedSender();
    Assert::true(stream_set_blocking($sender, true));
    Assert::true(stream_set_timeout($sender, 0, 20000));
    $dispatched = false;
    Event::defer(static function () use (&$dispatched) {
        $dispatched = true;
    });
    Assert::same(sendUntilBlocked($sender, $payload, $target), -1);
    Assert::true($dispatched);
    Assert::true(stream_get_meta_data($sender)['timed_out']);
    fclose($sender);
    $peer->close();

    // Cancellation resumes the pending sender instead of leaving it bound to the stream.
    [$sender, $peer, $target] = blockedSender();
    Assert::true(stream_set_blocking($sender, true));
    $result = new Channel(1);
    $cid = Coroutine::create(static function () use ($sender, $target, $payload, $result) {
        $sent = sendUntilBlocked($sender, $payload, $target);
        $result->push([$sent, stream_get_meta_data($sender)['timed_out']]);
    });
    Assert::true(Coroutine::exists($cid));
    Assert::true(Coroutine::cancel($cid));
    Assert::same($result->pop(1), [-1, false]);
    fclose($sender);
    $peer->close();

    foreach ([[false, 1], [false, 0], [true, 0]] as [$blocked, $timeout]) {
        [$sender, $peer, $target] = blockedSender();
        Assert::true(stream_set_blocking($sender, $blocked));
        Assert::true(stream_set_timeout($sender, $timeout));
        $dispatched = new Channel(1);
        Event::defer(static function () use ($dispatched) {
            $dispatched->push(true);
        });
        Assert::same(sendUntilBlocked($sender, $payload, $target), -1);
        Assert::same(sendUntilBlocked($sender, $payload), -1);
        Assert::true($dispatched->isEmpty());
        Assert::false(stream_get_meta_data($sender)['timed_out']);
        fclose($sender);
        $peer->close();
        Assert::true($dispatched->pop(1));
    }

    // Addressed datagrams, including empty packets, keep their boundaries and destination.
    $receiver = stream_socket_server('udp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
    $sender = stream_socket_server('udp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
    $target = stream_socket_get_name($receiver, false);
    foreach (['ping', '', 'pong'] as $packet) {
        Assert::same(stream_socket_sendto($sender, $packet, 0, $target), strlen($packet));
        Assert::same(stream_socket_recvfrom($receiver, 16), $packet);
    }
    fclose($sender);
    fclose($receiver);
});

Runtime::enableCoroutine(0);
echo "DONE\n";
?>
--EXPECT--
DONE
