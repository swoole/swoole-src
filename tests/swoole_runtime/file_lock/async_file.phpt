--TEST--
swoole_runtime/file_lock: async file
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

// disable file hook
Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_ALL & ~SWOOLE_HOOK_FILE);

$file = tempnam(sys_get_temp_dir(), 'swoole-flock-');
$exclusive = new Swoole\Coroutine\Channel(1);
$shared = new Swoole\Coroutine\Channel(1);
$release = new Swoole\Coroutine\Channel(1);

go(function () use ($file, $exclusive, $shared, $release) {
    $f = fopen('async.file://' . $file, 'w+');
    Assert::true(flock($f, LOCK_EX));
    $exclusive->push(true);
    co::sleep(0.01);
    Assert::true(flock($f, LOCK_UN));

    // A shared lock must remain compatible with the other coroutine's held shared lock.
    Assert::true($shared->pop(5));
    Assert::true(flock($f, LOCK_SH | LOCK_NB));
    Assert::true(flock($f, LOCK_UN));
    $release->push(true);
    fclose($f);
});

go(function () use ($file, $exclusive, $shared, $release) {
    Assert::true($exclusive->pop(5));
    $f = fopen('async.file://' . $file, 'w+');
    Assert::true(flock($f, LOCK_SH));
    $shared->push(true);
    Assert::true($release->pop(5));
    Assert::true(flock($f, LOCK_UN));
    fclose($f);
});

Swoole\Event::wait();
unlink($file);
?>
--EXPECT--
