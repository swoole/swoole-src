--TEST--
swoole_event: a callback destructor may call Event::* while the finished event loop is released
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;

[$a, $b] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
$fds = [$a, $b];
$destructed = 0;

foreach ($fds as $fd) {
    Event::add($fd, new class($fds) {
        public function __construct(private array $fds) {}

        public function __invoke($fd): void {}

        public function __destruct()
        {
            global $destructed;
            $destructed++;
            // Every descriptor is already unregistered, including the ones released before this one.
            foreach ($this->fds as $fd) {
                Assert::false(Event::isset($fd));
            }
        }
    });
}

Event::defer(function () {
    Event::exit();
});
Event::wait();

Assert::same($destructed, 2);
echo "DONE\n";
?>
--EXPECT--
DONE
