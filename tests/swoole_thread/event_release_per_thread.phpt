--TEST--
swoole_thread: an event loop finished in one thread keeps the descriptors of another thread
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_nts();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;
use Swoole\Thread;

if (empty(Thread::getArguments())) {
    [$a, $b] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    Assert::notSame(Event::add($a, function ($stream) {
        echo fread($stream, 16), "\n";
        Event::del($stream);
    }), false);

    // Each thread leaves a registered descriptor on a loop that ends, which frees its reactor.
    for ($i = 0; $i < 4; $i++) {
        (new Thread(__FILE__, $i))->join();
    }

    Assert::true(Event::isset($a), 'the main thread registration must survive');
    fwrite($b, 'MAIN');
    Event::wait();
    echo "DONE\n";
} else {
    [$c, $d] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    Assert::notSame(Event::add($c, function () {}), false);
    Assert::true(Event::cycle(function () {}));
    Event::defer(function () {
        Event::exit();
    });
    Event::wait();
    Assert::false(Event::isset($c), 'the registration ends with the loop of its own thread');
}
?>
--EXPECT--
MAIN
DONE
