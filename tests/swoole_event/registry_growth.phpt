--TEST--
swoole_event: descriptors remain associated with their callbacks across growth and re-registration
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;

$pairs = [];
$seen = [];
$register = function ($reader, int $id) use (&$seen) {
    $fd = Event::add($reader, function ($stream) use ($id, &$seen) {
        Assert::same(fread($stream, 1), chr($id));
        Assert::true(Event::del($stream));
        $seen[] = $id;
    });
    Assert::notSame($fd, false);
};
for ($i = 0; $i < 64; $i++) {
    $pairs[$i] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    $register($pairs[$i][0], $i);
}
foreach ($pairs as $id => [$reader]) {
    if ($id % 2 === 0) {
        Assert::true(Event::del($reader));
        Assert::false(Event::isset($reader));
    }
}
foreach ($pairs as $id => [$reader, $writer]) {
    if ($id % 2 === 0) {
        $register($reader, $id);
    }
    Assert::true(Event::isset($reader));
    fwrite($writer, chr($id));
}
Event::wait();
sort($seen);
Assert::same($seen, range(0, 63));
echo "DONE\n";
?>
--EXPECT--
DONE
