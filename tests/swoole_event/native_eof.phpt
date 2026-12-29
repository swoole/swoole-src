--TEST--
swoole_event: native TCP delivers queued data before notifying peer EOF
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

[$reader, $writer] = event_tcp_pair();
$received = '';
$eof = false;
Assert::integer(Event::add($reader, static function ($stream) use (&$received, &$eof) {
    $data = fread($stream, 4096);
    Assert::string($data);
    $received .= $data;
    if (feof($stream)) {
        $eof = true;
        Assert::true(Event::del($stream));
    }
}));
Assert::same(fwrite($writer, 'payload'), 7);
fclose($writer);
Event::wait();
Assert::same($received, 'payload');
Assert::true($eof);
fclose($reader);
echo "DONE\n";
?>
--EXPECT--
DONE
