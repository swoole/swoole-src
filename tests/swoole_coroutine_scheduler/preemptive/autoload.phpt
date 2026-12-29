--TEST--
swoole_coroutine_scheduler/preemptive: do not preempt during class autoloading
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_not_linux();
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Event;

use function Swoole\Coroutine\run;

$autoloader = static function (string $class): void {
    switch ($class) {
        case 'PreemptAutoloadChild':
            class PreemptAutoloadChild extends PreemptAutoloadParent
            {
            }
            break;
        case 'PreemptAutoloadParent':
            $end = hrtime(true) + 40_000_000;
            while (hrtime(true) < $end) {
                strlen('work');
            }
            class PreemptAutoloadParent
            {
            }
            break;
        case 'PreemptAutoloadBrokenChild':
            class PreemptAutoloadBrokenChild extends PreemptAutoloadBrokenParent
            {
            }
            break;
        case 'PreemptAutoloadBrokenParent':
            throw new RuntimeException('parent load failed');
        case 'PreemptAutoloadDisabledChild':
            class PreemptAutoloadDisabledChild
            {
            }
            break;
    }
};

spl_autoload_register($autoloader);

Coroutine::set([
    'enable_preemptive_scheduler' => true,
    'hook_flags' => 0,
]);

$loaded = [];

try {
    run(static function () use (&$loaded): void {
        Coroutine::create(static function () use (&$loaded): void {
            $loaded[1] = (new PreemptAutoloadChild())::class;

            try {
                new PreemptAutoloadBrokenChild();
                Assert::true(false);
            } catch (RuntimeException $e) {
                Assert::same($e->getMessage(), 'parent load failed');
            }

            $running = true;
            Event::defer(static function () use (&$running): void {
                $running = false;
            });
            $deadline = hrtime(true) + 2_000_000_000;
            while ($running && hrtime(true) < $deadline) {
                usleep(1000);
            }
            Assert::false($running);

            Assert::true(Coroutine::disableScheduler());
            Assert::same((new PreemptAutoloadDisabledChild())::class, 'PreemptAutoloadDisabledChild');
            Assert::false(Coroutine::disableScheduler());
            Assert::true(Coroutine::enableScheduler());
        });

        Coroutine::create(static function () use (&$loaded): void {
            $loaded[2] = (new PreemptAutoloadChild())::class;
        });
    });

    Assert::same($loaded[1], 'PreemptAutoloadChild');
    Assert::same($loaded[2], 'PreemptAutoloadChild');
    echo "DONE\n";
} finally {
    spl_autoload_unregister($autoloader);
}
?>
--EXPECT--
DONE
