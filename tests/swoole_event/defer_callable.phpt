--TEST--
swoole_event: defer reports the rejected callable name and accepts the next valid method
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use SwooleTest\Assert;

class DeferredHandler
{
    private function hidden(): void {}

    public function run(): void
    {
        echo "DONE\n";
    }
}

$handler = new DeferredHandler();
set_error_handler(static function ($level, $message) {
    echo $message, "\n";
    return true;
});
Assert::false(Event::defer('missing_defer_function'));
Assert::false(Event::defer([$handler, 'hidden']));
restore_error_handler();

Assert::true(Event::defer([$handler, 'run']));
unset($handler);
Event::wait();
?>
--EXPECT--
Swoole\Event::defer(): function 'missing_defer_function' is not callable
Swoole\Event::defer(): function 'DeferredHandler::hidden' is not callable
DONE
