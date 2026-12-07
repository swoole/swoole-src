--TEST--
swoole_coroutine_system: waitEvent cancellation, exclusive registration and descriptor reuse
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/wait_event_test.php';

use Swoole\Coroutine;
use Swoole\Coroutine\System;

Coroutine::set(['hook_flags' => 0]);
Coroutine\run(function () {
    [$client, $peer] = wait_event_test_pair();
    foreach ([false, true, false, true] as $throw) {
        $finished = false;
        $cid = go(function () use ($client, $throw, &$finished) {
            try {
                Assert::false(System::waitEvent($client, SWOOLE_EVENT_READ, -1));
                Assert::false($throw, 'throwing cancellation returned normally');
                // ext/sockets does not expose ECANCELED on every supported PHP build.
                Assert::greaterThan(swoole_last_error(), 0);
                Assert::notEq(swoole_last_error(), SOCKET_ETIMEDOUT);
            } catch (Swoole\Coroutine\CanceledException $e) {
                Assert::true($throw);
            }
            $finished = true;
        });
        // A positive wait is exclusive even if the new request is immediately writable.
        Assert::false(System::waitEvent($client, SWOOLE_EVENT_WRITE, 1));
        Assert::same(swoole_last_error(), SOCKET_EBUSY);
        // A zero-timeout probe never replaces the pending registration.
        Assert::same(System::waitEvent($client, SWOOLE_EVENT_WRITE, 0), SWOOLE_EVENT_WRITE);
        Assert::true(Coroutine::cancel($cid, $throw));
        Assert::true($finished);

        Assert::false(System::waitEvent($client, SWOOLE_EVENT_READ, 0.005));
        Assert::same(swoole_last_error(), SOCKET_ETIMEDOUT);
        Swoole\Timer::after(5, function () use ($peer) {
            Assert::same(fwrite($peer, 'x'), 1);
        });
        Assert::same(System::waitEvent($client, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
        Assert::same(fread($client, 1), 'x');
    }
    Assert::true(fclose($client));
    Assert::true(fclose($peer));
});
echo "DONE\n";
?>
--EXPECT--
DONE
